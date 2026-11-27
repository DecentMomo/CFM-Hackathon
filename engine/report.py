"""Self-contained reporting for EndpointGuard audit results."""
from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any


def _text(value: Any) -> str:
    return html.escape(str(value if value is not None else "—"))


def _csv_text(findings: list[dict]) -> str:
    fields = [
        "asset_id", "hostname", "program_id", "product", "installed_version",
        "advisory_id", "fixed_version", "cvss", "exploitation", "risk", "patch_hours",
    ]
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(findings)
    return stream.getvalue()


def _markdown(result: dict, self_test_result: dict) -> str:
    summary = result.get("summary", {})
    compliance = result.get("compliance", {})
    schedule = result.get("schedule", {})
    decisions = result.get("policy_decisions", [])
    findings = result.get("vulnerabilities", [])
    remediation = result.get("remediation", [])
    controls = result.get("compensating_controls", [])
    trend = result.get("trend", {})
    lines = [
        "# EndpointGuard Audit Report", "",
        "## Executive summary", "",
        f"- Assets assessed: **{summary.get('asset_count', 0)}**",
        f"- Applications evaluated: **{summary.get('program_count', 0)}**",
        f"- Vulnerabilities: **{summary.get('vulnerability_count', len(findings))}**",
        f"- Total risk: **{summary.get('total_risk', 0)}**",
        f"- Compliance: **{compliance.get('overall_score', compliance.get('score', 0))}%**",
        "",
        "## Application-control policy", "",
        "| Decision | Count |", "|---|---:|",
        f"| Allow | {summary.get('allowed_count', sum(d.get('decision') == 'allow' for d in decisions))} |",
        f"| Deny | {summary.get('denied_count', sum(d.get('decision') == 'deny' for d in decisions))} |",
        "", "Policy precedence: explicit blocklist → writable-path guard → approved hash → "
        "trusted publisher/path/minimum version → default deny.", "",
        "## Vulnerabilities", "",
        "| Asset | Product | Advisory | CVSS | Exploitation | Risk | Fix |",
        "|---|---|---|---:|---|---:|---|",
    ]
    if findings:
        lines += [
            f"| {_text(x.get('hostname', x.get('asset_id')))} | {_text(x.get('product'))} | "
            f"{_text(x.get('advisory_id'))} | {x.get('cvss', 0)} | {_text(x.get('exploitation'))} | "
            f"{x.get('risk', 0)} | {_text(x.get('fixed_version') or 'No vendor patch')} |"
            for x in findings
        ]
    else:
        lines.append("| — | No vulnerability findings | — | — | — | — | — |")
    lines += [
        "", "Risk formula: `CVSS × exploitation multiplier × asset criticality`.", "",
        "## Patch schedule", "",
        f"- Risk covered: **{schedule.get('total_risk', 0)} / "
        f"{schedule.get('total_available_risk', 0)} ({schedule.get('risk_covered_percent', 0)}%)**",
        f"- Optimal gain over ratio-greedy: **{result.get('schedule_improvement', 0)} risk points**",
        "", "| Window | Used hours | Scheduled patches |", "|---|---:|---:|",
    ]
    scheduled = schedule.get("scheduled", {})
    if scheduled:
        for window, rows in scheduled.items():
            lines.append(f"| {_text(window)} | {schedule.get('used_hours', {}).get(window, 0)} | {len(rows)} |")
    else:
        lines.append("| — | 0 | 0 |")
    lines += ["", f"Deferred patches: **{len(schedule.get('deferred', []))}**.", "",
              "## Compliance", "",
              "| Asset | Score | Passed | Failed |", "|---|---:|---:|---:|"]
    per_asset = compliance.get("per_asset", [])
    if per_asset:
        lines += [
            f"| {_text(x.get('hostname', x.get('asset_id')))} | {x.get('score', 0)}% | "
            f"{x.get('passed', 0)} | {x.get('failed', 0)} |" for x in per_asset
        ]
    else:
        lines.append("| — | — | — | — |")
    lines += ["", "## 30 / 60 / 90-day remediation", ""]
    for day in (30, 60, 90):
        rows = [x for x in remediation if int(x.get("due_in_days", 90)) <= day and
                (day == 30 or int(x.get("due_in_days", 90)) > day - 30)]
        lines += [f"### {day} days", ""]
        lines += ([f"- **{_text(x.get('asset_id'))} · {_text(x.get('owner_role'))}:** "
                   f"{_text(x.get('action'))}" for x in rows] or ["- No actions."])
        lines.append("")
    lines += ["## Compensating controls", ""]
    lines += ([f"- **{_text(x.get('asset_id'))}:** {', '.join(map(str, x.get('controls', [])))} "
               f"({x.get('estimated_reduction_percent', 0)}% estimated reduction)"
               for x in controls] or ["- No compensating controls required."])
    lines += ["", "## Trend", ""]
    if trend.get("available"):
        lines += [f"- Direction: **{trend.get('direction', 'unchanged')}**",
                  f"- Compliance change: **{trend.get('delta', 0):+} points**"]
        for name, metric in trend.get("metrics", {}).items():
            lines.append(f"- {_text(name.replace('_', ' ').title())}: "
                         f"{metric.get('previous', 0)} → {metric.get('current', 0)} "
                         f"({metric.get('delta', 0):+})")
    else:
        lines.append("- No prior audit is available.")
    decisions_test = self_test_result.get("decisions", {})
    vuln_test = self_test_result.get("vulnerability_matches", {})
    lines += ["", "## Self-test", "",
              f"- Overall: **{'PASS' if self_test_result.get('passed') else 'FAIL'}**",
              f"- Policy decisions: **{decisions_test.get('matched', 0)}/"
              f"{decisions_test.get('total', 0)}**",
              f"- Vulnerability matches: **{vuln_test.get('matched', 0)}/"
              f"{vuln_test.get('total', 0)}**",
              f"- Optimal schedule: **{'yes' if self_test_result.get('schedule', {}).get('optimal') else 'no'}**",
              ""]
    return "\n".join(lines)


def _html_document(result: dict, self_test_result: dict, csv_data: str) -> str:
    payload = json.dumps(
        {"audit": result, "selfTest": self_test_result, "csv": csv_data},
        ensure_ascii=False, separators=(",", ":"),
    ).replace("</", "<\\/")
    return """<!doctype html>
<html lang="en" data-theme="auto"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>EndpointGuard Audit</title>
<style>
:root{--bg:#f5f5f7;--panel:rgba(255,255,255,.82);--solid:#fff;--text:#1d1d1f;--muted:#6e6e73;--line:rgba(0,0,0,.09);--blue:#0071e3;--green:#28a745;--amber:#d97706;--red:#d92d20;--purple:#7857d8;--shadow:0 12px 35px rgba(0,0,0,.08);--radius:22px}
html[data-theme=dark]{--bg:#09090b;--panel:rgba(28,28,30,.82);--solid:#1c1c1e;--text:#f5f5f7;--muted:#a1a1a6;--line:rgba(255,255,255,.11);--blue:#2997ff;--green:#32d74b;--amber:#ff9f0a;--red:#ff453a;--purple:#bf5af2;--shadow:0 15px 40px rgba(0,0,0,.35)}
@media(prefers-color-scheme:dark){html[data-theme=auto]{--bg:#09090b;--panel:rgba(28,28,30,.82);--solid:#1c1c1e;--text:#f5f5f7;--muted:#a1a1a6;--line:rgba(255,255,255,.11);--blue:#2997ff;--green:#32d74b;--amber:#ff9f0a;--red:#ff453a;--purple:#bf5af2;--shadow:0 15px 40px rgba(0,0,0,.35)}}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",sans-serif;transition:background .3s,color .3s}button,input,select{font:inherit}button,.button{border:1px solid var(--line);border-radius:11px;background:var(--solid);color:var(--text);padding:9px 13px;cursor:pointer;text-decoration:none;transition:transform .15s,background .2s,box-shadow .2s}button:hover,.button:hover{transform:translateY(-1px);box-shadow:0 5px 16px rgba(0,0,0,.1)}:focus-visible{outline:3px solid color-mix(in srgb,var(--blue) 40%,transparent);outline-offset:2px}.top{height:64px;position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;padding:0 28px;background:var(--panel);backdrop-filter:saturate(180%) blur(22px);border-bottom:1px solid var(--line)}.brand{font-weight:750;letter-spacing:-.3px}.brand i{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:9px;background:linear-gradient(145deg,var(--blue),var(--purple));color:white;font-style:normal;margin-right:9px}.actions{display:flex;gap:8px}.layout{max-width:1540px;margin:auto;display:grid;grid-template-columns:220px minmax(0,1fr);gap:28px;padding:26px}.side{position:sticky;top:90px;align-self:start;padding:12px;background:var(--panel);backdrop-filter:blur(20px);border:1px solid var(--line);border-radius:18px}.side a{display:block;color:var(--muted);text-decoration:none;padding:8px 11px;border-radius:9px}.side a:hover{background:var(--line);color:var(--text)}main{min-width:0}section{scroll-margin-top:82px;margin-bottom:46px}.eyebrow{color:var(--blue);font-weight:700;text-transform:uppercase;font-size:12px;letter-spacing:.08em}h1{font-size:clamp(34px,5vw,64px);line-height:1.04;letter-spacing:-.045em;margin:8px 0 15px;max-width:900px}h2{font-size:30px;letter-spacing:-.03em;margin:0 0 17px}h3{margin:0 0 8px;letter-spacing:-.015em}.lead{font-size:18px;color:var(--muted);max-width:760px}.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:16px}.card{grid-column:span 3;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:21px;box-shadow:var(--shadow);overflow:hidden;transition:transform .2s}.card:hover{transform:translateY(-2px)}.card.wide{grid-column:span 6}.card.full{grid-column:1/-1}.kpi b{display:block;font-size:34px;letter-spacing:-.04em}.muted{color:var(--muted)}.good{color:var(--green)}.bad{color:var(--red)}.warn{color:var(--amber)}.ring{width:190px;height:190px;margin:auto;display:grid;place-items:center;position:relative}.ring svg{position:absolute;inset:0;transform:rotate(-90deg)}.ring circle{fill:none;stroke-width:13}.ring .track{stroke:var(--line)}.ring .value{stroke:var(--blue);stroke-linecap:round;stroke-dasharray:502;animation:draw 1.2s ease both}.ring strong{font-size:36px}@keyframes draw{from{stroke-dashoffset:502}}.chart{width:100%;height:auto}.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:13px}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:13px}.toolbar input,.toolbar select{min-width:150px;padding:10px 12px;border:1px solid var(--line);border-radius:11px;background:var(--solid);color:var(--text)}.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:16px;background:var(--panel)}table{width:100%;border-collapse:collapse;min-width:760px}th,td{text-align:left;padding:12px 14px;border-bottom:1px solid var(--line)}th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.045em;background:var(--panel);position:sticky;top:0}tr:last-child td{border-bottom:0}tbody tr[data-click]{cursor:pointer}tbody tr[data-click]:hover{background:var(--line)}.pill{display:inline-flex;padding:3px 8px;border-radius:99px;background:var(--line);font-size:12px;font-weight:650}.pill.allow,.pill.pass{color:var(--green)}.pill.deny,.pill.fail,.pill.critical{color:var(--red)}.heat{overflow:auto}.heat-grid{display:grid;gap:4px;min-width:850px}.heat-cell{height:30px;border-radius:7px;display:grid;place-items:center;font-size:11px}.heat-cell.pass{background:color-mix(in srgb,var(--green) 25%,var(--solid));color:var(--green)}.heat-cell.fail{background:color-mix(in srgb,var(--red) 22%,var(--solid));color:var(--red)}.heat-label{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;align-content:center}.columns{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.column{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:17px}.task{background:var(--solid);border:1px solid var(--line);border-left:4px solid var(--blue);border-radius:12px;padding:12px;margin:9px 0}.task small{color:var(--muted)}.gantt{display:grid;grid-template-columns:150px 1fr;gap:8px;align-items:center}.bar-bg{height:30px;border-radius:8px;background:var(--line);overflow:hidden}.bar{height:100%;display:flex;align-items:center;padding:0 10px;color:white;background:linear-gradient(90deg,var(--blue),var(--purple));border-radius:8px;min-width:3px;font-size:12px}.slider-row{display:flex;align-items:center;gap:15px}.slider-row input{width:min(420px,60vw)}.compare{display:grid;grid-template-columns:1fr 1fr;border:1px solid var(--line);border-radius:20px;overflow:hidden}.compare>div{padding:24px}.compare>div:last-child{background:linear-gradient(145deg,color-mix(in srgb,var(--blue) 13%,var(--solid)),color-mix(in srgb,var(--purple) 10%,var(--solid)))}.drawer{position:fixed;inset:0 0 0 auto;width:min(520px,100%);height:100%;z-index:40;background:var(--solid);box-shadow:-20px 0 55px rgba(0,0,0,.22);padding:25px;overflow:auto;transform:translateX(105%);transition:transform .28s ease}.drawer.open{transform:none}.drawer-head{display:flex;justify-content:space-between;align-items:center}.chain{border-left:2px solid var(--line);margin:18px 8px;padding-left:18px}.chain-step{position:relative;padding:0 0 18px}.chain-step:before{content:"";position:absolute;left:-24px;top:5px;width:10px;height:10px;border-radius:50%;background:var(--blue)}.backdrop{position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:35;opacity:0;pointer-events:none;transition:opacity .25s}.backdrop.open{opacity:1;pointer-events:auto}.empty{text-align:center;color:var(--muted);padding:26px}.footer{padding:30px 0;color:var(--muted);border-top:1px solid var(--line)}
.compare{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--line);border-radius:22px;overflow:hidden;background:var(--panel);box-shadow:var(--shadow)}.compare-item{position:relative;padding:24px;border-right:1px solid var(--line);min-height:235px;transition:background .2s,transform .2s}.compare-item:last-child{border-right:0}.compare-item:hover{background:var(--solid)}.compare-item.endpointguard{background:linear-gradient(145deg,color-mix(in srgb,var(--blue) 14%,var(--solid)),color-mix(in srgb,var(--purple) 12%,var(--solid)))}.compare-icon{display:grid;place-items:center;width:42px;height:42px;margin-bottom:22px;border-radius:13px;background:var(--line);color:var(--text);font-size:13px;font-weight:800}.endpointguard .compare-icon{background:linear-gradient(145deg,var(--blue),var(--purple));color:#fff}.compare-label{color:var(--blue);font-size:13px;font-weight:750;text-transform:uppercase;letter-spacing:.055em}
@media(max-width:980px){.layout{grid-template-columns:1fr}.side{display:none}.card{grid-column:span 6}.columns{grid-template-columns:1fr}.top{padding:0 15px}.compare{grid-template-columns:repeat(2,1fr)}.compare-item:nth-child(2){border-right:0}.compare-item:nth-child(-n+2){border-bottom:1px solid var(--line)}}@media(max-width:620px){.layout{padding:18px 12px}.card,.card.wide{grid-column:1/-1}.actions .text{display:none}.compare{grid-template-columns:1fr}.compare-item,.compare-item:nth-child(2){border-right:0;border-bottom:1px solid var(--line)}.compare-item:last-child{border-bottom:0}.top{height:58px}.brand i{display:none}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation-duration:.01ms!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}
@media print{.top,.side,.toolbar,.slider-row,.no-print{display:none!important}.layout{display:block;padding:0}.card,.column{box-shadow:none;break-inside:avoid}section{break-inside:auto}.drawer,.backdrop{display:none}body{background:white;color:black}}
</style></head><body>
<header class="top"><div class="brand"><i>EG</i>EndpointGuard</div><div class="actions">
<button id="theme" aria-label="Change color theme">◐ <span class="text">Theme</span></button>
<button id="jsonDownload">↓ <span class="text">JSON</span></button><button id="csvDownload">↓ <span class="text">CSV</span></button>
<button onclick="window.print()">⎙ <span class="text">Print / PDF</span></button></div></header>
<div class="layout"><nav class="side" aria-label="Report sections">
<a href="#overview">Overview</a><a href="#applications">Applications</a><a href="#vulnerabilities">Vulnerabilities</a>
<a href="#patching">Patch plan</a><a href="#compliance">Compliance</a><a href="#remediation">Remediation</a>
<a href="#controls">Controls & trend</a><a href="#validation">Self-test</a><a href="#why">Why EndpointGuard</a></nav>
<main><section id="overview"><div class="eyebrow">Endpoint posture intelligence</div><h1>Decisions you can explain. Risk you can reduce.</h1>
<p class="lead">An offline, evidence-led view of application policy, exploitable vulnerabilities, patch optimization, and endpoint compliance.</p>
<div class="grid" id="overviewGrid"></div></section>
<section id="applications"><h2>Application decisions</h2><div class="toolbar"><input id="appSearch" type="search" placeholder="Search app, asset, signer…" aria-label="Search applications"><select id="appDecision" aria-label="Filter by decision"><option value="">All decisions</option><option>allow</option><option>deny</option></select><select id="appAsset" aria-label="Filter applications by asset"><option value="">All assets</option></select></div><div class="table-wrap"><table><thead><tr><th>Application</th><th>Asset</th><th>Publisher</th><th>Version</th><th>Decision</th><th>Rule</th></tr></thead><tbody id="appsBody"></tbody></table></div></section>
<section id="vulnerabilities"><h2>Vulnerability exposure</h2><p class="muted">Risk = CVSS × exploitation multiplier × asset criticality.</p><div class="toolbar"><select id="vulnAsset" aria-label="Filter vulnerabilities by asset"><option value="">All assets</option></select><select id="vulnSeverity" aria-label="Filter by severity"><option value="">All severities</option><option value="critical">Critical (≥50)</option><option value="high">High (25–49.99)</option><option value="medium">Medium (&lt;25)</option></select></div><div class="table-wrap"><table><thead><tr><th>Asset</th><th>Product</th><th>Advisory</th><th>CVSS</th><th>Exploitation</th><th>Risk</th><th>Fix</th></tr></thead><tbody id="vulnBody"></tbody></table></div></section>
<section id="patching"><h2>Patch optimization</h2><div class="card full"><div class="slider-row"><label for="hours"><b>Maintenance budget: <span id="hoursValue"></span> hours</b></label><input id="hours" type="range" min="0" step=".25" aria-label="Maintenance hours"></div><p class="muted" id="livePlan"></p><div id="gantt" class="gantt"></div></div><div class="grid" style="margin-top:16px"><div class="card wide" id="scheduleSummary"></div><div class="card wide" id="deferredSummary"></div></div></section>
<section id="compliance"><h2>Compliance heatmap</h2><p class="muted">All 15 weighted controls by endpoint. Hover or focus a cell for control details.</p><div class="card full heat"><div id="heatmap"></div></div></section>
<section id="remediation"><h2>30 / 60 / 90-day remediation</h2><div class="columns" id="remediationColumns"></div></section>
<section id="controls"><h2>Controls and trend</h2><div class="grid"><div class="card wide" id="controlsCard"></div><div class="card wide" id="trendCard"></div></div></section>
<section id="validation"><h2>Built-in validation</h2><div class="grid" id="testGrid"></div></section>
<section id="why"><h2>Why EndpointGuard</h2><p class="muted">Point tools solve one part of the endpoint-risk lifecycle. EndpointGuard connects the full decision path.</p><div class="compare" role="list" aria-label="Endpoint security capability comparison"><div class="compare-item" role="listitem"><span class="compare-icon">E</span><h3>AppLocker / WDAC</h3><p class="compare-label">Enforce only</p><p class="muted">Controls which applications may execute.</p></div><div class="compare-item" role="listitem"><span class="compare-icon">F</span><h3>Vulnerability scanners</h3><p class="compare-label">Find only</p><p class="muted">Identifies vulnerable software and exposure.</p></div><div class="compare-item" role="listitem"><span class="compare-icon">A</span><h3>CIS-CAT</h3><p class="compare-label">Audit only</p><p class="muted">Measures configuration against benchmarks.</p></div><div class="compare-item endpointguard" role="listitem"><span class="compare-icon">EG</span><h3>EndpointGuard</h3><p class="compare-label">Enforce + find + audit</p><p>All three capabilities, plus optimal patch planning.</p></div></div></section>
<footer class="footer">Generated locally by EndpointGuard · No network connection or external dependency required.</footer></main></div>
<div class="backdrop" id="backdrop"></div><aside class="drawer" id="drawer" role="dialog" aria-modal="true" aria-labelledby="drawerTitle"><div class="drawer-head"><h2 id="drawerTitle">Decision details</h2><button id="drawerClose" aria-label="Close details">✕</button></div><div id="drawerContent"></div></aside>
<script id="report-data" type="application/json">__PAYLOAD__</script>
<script>
(()=>{"use strict";const D=JSON.parse(document.getElementById("report-data").textContent),A=D.audit||{},S=D.selfTest||{},q=s=>document.querySelector(s),esc=v=>String(v??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])),num=v=>Number(v||0),empty=(cols,msg)=>`<tr><td colspan="${cols}" class="empty">${msg}</td></tr>`,pill=v=>`<span class="pill ${esc(v)}">${esc(v)}</span>`,assets=A.assets||[],assetName=id=>(assets.find(x=>x.id===id)||{}).hostname||id||"—";
const download=(name,text,type)=>{const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};q("#jsonDownload").onclick=()=>download("audit_results.json",JSON.stringify(A,null,2),"application/json");q("#csvDownload").onclick=()=>download("findings.csv",D.csv,"text/csv");
let theme=localStorage.getItem("endpointguard-theme")||"auto";document.documentElement.dataset.theme=theme;q("#theme").onclick=()=>{theme=theme==="auto"?"light":theme==="light"?"dark":"auto";document.documentElement.dataset.theme=theme;localStorage.setItem("endpointguard-theme",theme);q("#theme").title=`Theme: ${theme}`};
const sm=A.summary||{},co=A.compliance||{},dec=A.policy_decisions||[],vul=A.vulnerabilities||[],sched=A.schedule||{},greedy=A.greedy_schedule||{};
const risks={};vul.forEach(x=>risks[x.asset_id]=(risks[x.asset_id]||0)+num(x.risk));const maxRisk=Math.max(1,...Object.values(risks));const bars=assets.map((a,i)=>{const v=risks[a.id]||0,w=90*v/maxRisk;return `<g transform="translate(0 ${i*31})"><text x="0" y="17" fill="currentColor" font-size="12">${esc(a.hostname)}</text><rect x="105" y="3" width="90%" height="18" rx="6" fill="var(--line)"/><rect x="105" y="3" width="${w}%" height="18" rx="6" fill="var(--red)"/><text x="${110+w} " y="17" fill="currentColor" font-size="11">${v.toFixed(1)}</text></g>`}).join("");
const allow=num(sm.allowed_count),deny=num(sm.denied_count),total=Math.max(1,allow+deny),angle=allow/total*360;const donut=`<div style="width:160px;height:160px;border-radius:50%;margin:12px auto;background:conic-gradient(var(--green) 0 ${angle}deg,var(--red) ${angle}deg 360deg);display:grid;place-items:center"><div style="width:105px;height:105px;border-radius:50%;background:var(--solid);display:grid;place-items:center;text-align:center"><b>${allow+deny}</b><small>decisions</small></div></div><div class="legend"><span><i class="dot" style="background:var(--green)"></i>${allow} allow</span><span><i class="dot" style="background:var(--red)"></i>${deny} deny</span></div>`;
const score=num(co.overall_score??co.score),circ=2*Math.PI*80,off=circ*(1-score/100),vulnerablePrograms=new Set(vul.map(x=>x.program_id).filter(Boolean)).size,riskReduced=num(sched.total_risk);q("#overviewGrid").innerHTML=`<div class="card wide"><h3>Compliance posture</h3><div class="ring"><svg viewBox="0 0 190 190" aria-label="${score}% compliant"><circle class="track" cx="95" cy="95" r="80"/><circle class="value" cx="95" cy="95" r="80" style="stroke-dasharray:${circ};stroke-dashoffset:${off}"/></svg><strong>${score}%</strong></div></div><div class="card wide"><h3>Policy outcomes</h3>${donut}</div>${[["Programs audited",sm.program_count],["Allowed",sm.allowed_count],["Denied",sm.denied_count],["Vulnerable programs",vulnerablePrograms],["Total risk",sm.total_risk],["Risk reduced by plan",riskReduced]].map(x=>`<div class="card kpi"><span class="muted">${x[0]}</span><b>${num(x[1])}</b></div>`).join("")}<div class="card full"><h3>Risk by asset</h3>${assets.length?`<svg class="chart" viewBox="0 0 700 ${assets.length*31}" role="img" aria-label="Risk by asset">${bars}</svg>`:`<div class="empty">No assets to chart.</div>`}</div>`;
const fillAssets=(sel,rows,key="asset_id")=>{[...new Set(rows.map(x=>x[key]).filter(Boolean))].sort().forEach(id=>sel.insertAdjacentHTML("beforeend",`<option value="${esc(id)}">${esc(assetName(id))}</option>`))};fillAssets(q("#appAsset"),dec);fillAssets(q("#vulnAsset"),vul);
let priorFocus=null;const openDrawer=d=>{priorFocus=document.activeElement;q("#drawerTitle").textContent=d.name||"Decision details";q("#drawerContent").innerHTML=`<p>${pill(d.decision)} <b>${esc(d.reason)}</b></p><dl><dt>Asset</dt><dd>${esc(assetName(d.asset_id))}</dd><dt>Path</dt><dd><code>${esc(d.path)}</code></dd><dt>Publisher</dt><dd>${esc(d.publisher||d.signer)}</dd><dt>SHA-256</dt><dd><code>${esc(d.sha256||d.hash)}</code></dd></dl><h3>Reasoning precedence chain</h3><div class="chain">${(d.reasoning_chain||[]).map((x,i)=>`<div class="chain-step"><b>${i+1}. ${esc(x.rule_id)}</b><br>${pill(x.outcome)}${x.details?`<pre>${esc(JSON.stringify(x.details,null,2))}</pre>`:""}</div>`).join("")||'<p class="muted">No reasoning chain recorded.</p>'}</div><h3>Risk flags</h3><p>${(d.risk_flags||[]).map(pill).join(" ")||"None"}</p>`;q("#drawer").classList.add("open");q("#backdrop").classList.add("open");q("#drawerClose").focus()};const closeDrawer=()=>{q("#drawer").classList.remove("open");q("#backdrop").classList.remove("open");priorFocus?.focus()};q("#drawerClose").onclick=closeDrawer;q("#backdrop").onclick=closeDrawer;document.addEventListener("keydown",e=>{if(e.key==="Escape")closeDrawer();if(e.key==="Tab"&&q("#drawer").classList.contains("open")){const f=[...q("#drawer").querySelectorAll("button,[href],input,select,[tabindex]:not([tabindex='-1'])")];if(!f.length)return;if(e.shiftKey&&document.activeElement===f[0]){e.preventDefault();f.at(-1).focus()}else if(!e.shiftKey&&document.activeElement===f.at(-1)){e.preventDefault();f[0].focus()}}});
const renderApps=()=>{const term=q("#appSearch").value.toLowerCase(),decision=q("#appDecision").value,asset=q("#appAsset").value,rows=dec.filter(x=>(!decision||x.decision===decision)&&(!asset||x.asset_id===asset)&&(!term||[x.name,x.asset_id,assetName(x.asset_id),x.publisher,x.signer,x.path].join(" ").toLowerCase().includes(term)));q("#appsBody").innerHTML=rows.map((x)=>{const i=dec.indexOf(x);return `<tr data-click="${i}" tabindex="0" aria-label="Open decision details for ${esc(x.name)}"><td><b>${esc(x.name)}</b><br><small class="muted">${esc(x.path)}</small></td><td>${esc(assetName(x.asset_id))}</td><td>${esc(x.publisher||x.signer)}</td><td>${esc(x.version)}</td><td>${pill(x.decision)}</td><td>${esc(x.rule_id||x.rule)}</td></tr>`}).join("")||empty(6,"No applications match these filters.");q("#appsBody").querySelectorAll("tr[data-click]").forEach(r=>{r.onclick=()=>openDrawer(dec[+r.dataset.click]);r.onkeydown=e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();openDrawer(dec[+r.dataset.click])}}})};["#appSearch","#appDecision","#appAsset"].forEach(s=>q(s).addEventListener("input",renderApps));renderApps();
const severity=x=>num(x.risk)>=50?"critical":num(x.risk)>=25?"high":"medium";const renderVulns=()=>{const a=q("#vulnAsset").value,s=q("#vulnSeverity").value,rows=vul.filter(x=>(!a||x.asset_id===a)&&(!s||severity(x)===s));q("#vulnBody").innerHTML=rows.map(x=>`<tr><td>${esc(x.hostname||assetName(x.asset_id))}</td><td><b>${esc(x.product)}</b><br><small>${esc(x.installed_version)}</small></td><td>${esc(x.advisory_id)}</td><td>${num(x.cvss).toFixed(1)}</td><td>${pill(x.exploitation)}</td><td><b class="${severity(x)==="critical"?"bad":severity(x)==="high"?"warn":""}">${num(x.risk).toFixed(2)}</b><br><small class="muted">${esc(x.risk_explanation?.calculation||"")}</small></td><td>${esc(x.fixed_version||"No patch")}</td></tr>`).join("")||empty(7,"No vulnerabilities match these filters.")};q("#vulnAsset").oninput=renderVulns;q("#vulnSeverity").oninput=renderVulns;renderVulns();
const scheduled=Object.entries(sched.scheduled||{}),allScheduled=scheduled.flatMap(([,x])=>x),deferred=sched.deferred||[];q("#scheduleSummary").innerHTML=`<h3>Scheduled · ${allScheduled.length}</h3><p><b>${num(sched.total_risk).toFixed(2)}</b> risk covered (${num(sched.risk_covered_percent).toFixed(1)}%).</p><p class="good">Optimal gained <b>${num(A.schedule_improvement).toFixed(2)}</b> vs ratio-greedy (${num(greedy.total_risk).toFixed(2)}).</p>${scheduled.map(([w,x])=>`<p><b>${esc(w)}</b> · ${num(sched.used_hours?.[w])}h · ${x.length} patches</p>`).join("")||'<div class="empty">No patches scheduled.</div>'}`;q("#deferredSummary").innerHTML=`<h3>Deferred · ${deferred.length}</h3>${deferred.slice(0,8).map(x=>`<p><b>${esc(x.product)}</b> on ${esc(x.hostname||x.asset_id)} · ${num(x.risk).toFixed(1)} risk</p>`).join("")||'<div class="empty">Nothing deferred.</div>'}`;
const candidates=A.patch_candidates||[],defaultHours=Math.max(0,Object.values(sched.used_hours||{}).reduce((a,b)=>a+num(b),0)),maxHours=Math.max(1,Math.ceil(candidates.reduce((a,x)=>a+num(x.hours),0)));q("#hours").max=maxHours;q("#hours").value=Math.min(maxHours,defaultHours);const knapsack=hours=>{const cap=Math.round(hours*4),dp=Array(cap+1).fill(null).map(()=>({risk:0,items:[]}));candidates.forEach((x,idx)=>{const cost=Math.max(1,Math.round(num(x.hours)*4));for(let c=cap;c>=cost;c--){const risk=dp[c-cost].risk+num(x.risk);if(risk>dp[c].risk)dp[c]={risk,items:[...dp[c-cost].items,idx]}}});return dp.reduce((a,b)=>b.risk>a.risk?b:a)};const live=()=>{const h=num(q("#hours").value),plan=knapsack(h),chosen=plan.items.map(i=>candidates[i]);q("#hoursValue").textContent=h.toFixed(2);q("#livePlan").innerHTML=`Exact 0/1 knapsack selects <b>${chosen.length}</b> patches and covers <b>${plan.risk.toFixed(2)}</b> risk points. Each patch is indivisible.`;q("#gantt").innerHTML=chosen.map(x=>`<div title="${esc(x.id)}">${esc(x.product)}<br><small>${esc(x.hostname||x.asset_id)}</small></div><div class="bar-bg"><div class="bar" style="width:${Math.max(3,100*num(x.hours)/Math.max(h,.01))}%">${num(x.hours)}h · ${num(x.risk).toFixed(1)} risk</div></div>`).join("")||'<div class="empty" style="grid-column:1/-1">No patch fits this maintenance budget.</div>'};q("#hours").oninput=live;live();
const matrix=co.matrix||{},controls=matrix.controls||[],matrixAssets=matrix.assets||[];q("#heatmap").innerHTML=controls.length?`<div class="heat-grid" style="grid-template-columns:135px repeat(${controls.length},minmax(42px,1fr))"><div></div>${controls.map(c=>`<div class="heat-label" title="${esc(c.title)}"><b>${esc(c.id)}</b></div>`).join("")}${matrixAssets.map(a=>`<div class="heat-label"><b>${esc(a.hostname||a.asset_id)}</b></div>${(a.values||[]).map((v,i)=>`<div tabindex="0" class="heat-cell ${v==="pass"?"pass":"fail"}" title="${esc(controls[i]?.id)} · ${esc(controls[i]?.title)} · weight ${esc(controls[i]?.weight)} · ${esc(v)}" aria-label="${esc(a.hostname)} ${esc(controls[i]?.title)} ${esc(v)}">${v==="pass"?"✓":"×"}</div>`).join("")}`).join("")}</div>`:'<div class="empty">No compliance matrix available.</div>';
const rem=A.remediation||[];q("#remediationColumns").innerHTML=[30,60,90].map((day,i)=>{const rows=rem.filter(x=>num(x.due_in_days)<=day&&(i===0||num(x.due_in_days)>[0,30,60][i]));return `<div class="column"><span class="eyebrow">${day} days</span><h3>${i===0?"Contain":i===1?"Harden":"Sustain"}</h3>${rows.map(x=>`<div class="task"><b>${esc(x.action)}</b><br><small>${esc(assetName(x.asset_id))} · ${esc(x.owner_role)} · ${esc(x.priority)}</small></div>`).join("")||'<div class="empty">No actions in this band.</div>'}</div>`}).join("");
const cc=A.compensating_controls||[];q("#controlsCard").innerHTML=`<h3>Compensating controls</h3>${cc.map(x=>`<div class="task"><b>${esc(assetName(x.asset_id))}</b> · ${esc(x.reason)}<br>${(x.controls||[]).map(pill).join(" ")}<br><small>${num(x.original_risk).toFixed(1)} → ${num(x.residual_risk).toFixed(1)} residual risk</small></div>`).join("")||'<div class="empty">No compensating controls required.</div>'}`;
const tr=A.trend||{};if(tr.available){const metrics=tr.metrics||{},entries=Object.entries(metrics),width=560;q("#trendCard").innerHTML=`<h3>Before → current</h3><svg class="chart" viewBox="0 0 ${width} ${entries.length*64+25}" role="img" aria-label="Audit trend">${entries.map(([name,m],i)=>{const max=Math.max(num(m.previous),num(m.current),1),p=350*num(m.previous)/max,c=350*num(m.current)/max,y=i*64;return `<g transform="translate(0 ${y})"><text y="13" fill="currentColor" font-size="12">${esc(name.replaceAll("_"," "))}</text><rect x="150" y="0" width="${p}" height="16" rx="5" fill="var(--muted)"/><rect x="150" y="22" width="${c}" height="16" rx="5" fill="var(--blue)"/><text x="${155+c}" y="35" fill="currentColor" font-size="11">${num(m.current)}</text></g>`}).join("")}</svg><div class="legend"><span><i class="dot" style="background:var(--muted)"></i>Before</span><span><i class="dot" style="background:var(--blue)"></i>Current</span></div><p class="${tr.direction==="improved"?"good":tr.direction==="declined"?"bad":""}">Compliance ${esc(tr.direction)} by ${num(tr.delta).toFixed(2)} points.</p>`}else q("#trendCard").innerHTML='<h3>Audit trend</h3><div class="empty">No prior audit is available for comparison.</div>';
const dt=S.decisions||{},vt=S.vulnerability_matches||{},st=S.schedule||{};q("#testGrid").innerHTML=`<div class="card kpi"><span class="muted">Overall</span><b class="${S.passed?"good":"bad"}">${S.passed?"PASS":"FAIL"}</b></div><div class="card kpi"><span class="muted">Policy decisions</span><b>${num(dt.matched)}/${num(dt.total)}</b></div><div class="card kpi"><span class="muted">Vulnerability matches</span><b>${num(vt.matched)}/${num(vt.total)}</b></div><div class="card kpi"><span class="muted">Optimal schedule</span><b class="${st.optimal?"good":"bad"}">${st.optimal?"Yes":"No"}</b></div>`;
})();
</script></body></html>""".replace("__PAYLOAD__", payload)


def write_reports(
    result: dict, self_test_result: dict | None, output_dir: str | Path
) -> dict[str, Path]:
    """Write all EndpointGuard report formats and return their paths.

    ``output_dir`` is created when necessary. The HTML is a single portable
    document: its styles, scripts, audit data, and downloadable exports are
    embedded and require no network access.
    """
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    self_test_result = self_test_result or {}
    findings = result.get("vulnerabilities", [])
    csv_data = _csv_text(findings)
    paths = {
        "html": output / "report.html",
        "markdown": output / "audit_report.md",
        "json": output / "audit_results.json",
        "csv": output / "findings.csv",
    }
    paths["json"].write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    paths["csv"].write_text(csv_data, encoding="utf-8", newline="")
    paths["markdown"].write_text(
        _markdown(result, self_test_result), encoding="utf-8"
    )
    paths["html"].write_text(
        _html_document(result, self_test_result, csv_data), encoding="utf-8"
    )
    return paths
