"""
koda.dashboard_server
───────────────────────
Local web server for team analytics dashboard.

    koda serve               # starts on http://localhost:7777
    koda serve --port 8080

Endpoints:
    GET /              HTML dashboard
    GET /api/trend     JSON trend data
    GET /api/worst     JSON worst files
    GET /api/runs      JSON recent runs
    GET /api/budget    JSON budget status
    GET /api/secrets   JSON secrets scan results (last run)
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path


def _json_response(data: object) -> tuple[str, int, dict]:
    return json.dumps(data, default=str), 200, {"Content-Type": "application/json"}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>koda Dashboard</title>
<style>
:root{--bg:#0f1117;--panel:#1a1d27;--border:#2e3250;--text:#e8eaf0;
      --dim:#6b7280;--accent:#f5c842;--crit:#ef4444;--warn:#f59e0b;
      --sugg:#3b82f6;--green:#10b981}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'SF Mono',monospace;padding:1.5rem}
h1{color:var(--accent);font-size:1.3rem;letter-spacing:.1em;margin-bottom:.25rem}
.meta{color:var(--dim);font-size:.8rem;margin-bottom:1.5rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:2rem}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:1rem 1.5rem}
.stat-num{font-size:1.8rem;font-weight:bold}
.stat-label{font-size:.75rem;color:var(--dim);text-transform:uppercase;letter-spacing:.1em}
.crit-num{color:var(--crit)}.warn-num{color:var(--warn)}.sugg-num{color:var(--sugg)}
.section{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:1.5rem}
.section h2{font-size:.9rem;color:var(--accent);margin-bottom:1rem;text-transform:uppercase;letter-spacing:.1em}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th{text-align:left;color:var(--dim);font-weight:normal;padding:.4rem .6rem;border-bottom:1px solid var(--border)}
td{padding:.4rem .6rem;border-bottom:1px solid #1e2235}
.crit{color:var(--crit)}.warn{color:var(--warn)}.green{color:var(--green)}
.chart{height:160px;display:flex;align-items:flex-end;gap:4px;padding-top:1rem}
.bar-wrap{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px}
.bar{width:100%;border-radius:2px 2px 0 0;min-height:2px;transition:height .3s}
.bar-crit{background:var(--crit)}.bar-warn{background:var(--warn)}
.bar-day{font-size:.6rem;color:var(--dim);transform:rotate(-45deg);margin-top:4px;white-space:nowrap}
.budget-bar{background:var(--border);border-radius:4px;height:8px;overflow:hidden;margin-top:.5rem}
.budget-fill{height:100%;border-radius:4px;background:var(--green);transition:width .5s}
.budget-fill.warn{background:var(--warn)}.budget-fill.crit{background:var(--crit)}
</style>
</head>
<body>
<h1>⬡ KODA DASHBOARD</h1>
<div class="meta" id="last-updated">Loading…</div>

<div class="grid" id="summary-stats"></div>

<div class="section">
  <h2>Critical Findings — Last 30 Days</h2>
  <div class="chart" id="trend-chart"></div>
</div>

<div class="grid" style="grid-template-columns:1fr 1fr">
  <div class="section">
    <h2>Worst Files</h2>
    <table><thead><tr><th>File</th><th>Critical</th><th>Warning</th></tr></thead>
    <tbody id="worst-table"></tbody></table>
  </div>
  <div class="section">
    <h2>Recent Runs</h2>
    <table><thead><tr><th>Time</th><th>Branch</th><th>Critical</th><th>Files</th></tr></thead>
    <tbody id="runs-table"></tbody></table>
  </div>
</div>

<div class="section" id="budget-section">
  <h2>Budget</h2>
  <div id="budget-content"></div>
</div>

<script>
async function load(url){const r=await fetch(url);return r.json()}

function fmt(s){const d=new Date(s);return d.toLocaleDateString()+' '+d.toLocaleTimeString().slice(0,5)}

async function render(){
  const [trend,worst,runs,budget]=await Promise.all([
    load('/api/trend'),load('/api/worst'),load('/api/runs'),load('/api/budget')
  ]);

  // Summary stats from last run
  const lastRun=runs[0]||{};
  document.getElementById('summary-stats').innerHTML=`
    <div class="stat"><div class="stat-num crit-num">${lastRun.n_critical||0}</div><div class="stat-label">Critical</div></div>
    <div class="stat"><div class="stat-num warn-num">${lastRun.n_warning||0}</div><div class="stat-label">Warnings</div></div>
    <div class="stat"><div class="stat-num">${lastRun.file_count||0}</div><div class="stat-label">Files Scanned</div></div>
    <div class="stat"><div class="stat-num" style="color:var(--green)">${runs.length}</div><div class="stat-label">Total Runs</div></div>
  `;
  document.getElementById('last-updated').textContent=`Last run: ${lastRun.ts?fmt(lastRun.ts):'never'} · Branch: ${lastRun.git_branch||'unknown'}`;

  // Trend chart
  const maxCrit=Math.max(1,...trend.map(r=>r.critical||0));
  document.getElementById('trend-chart').innerHTML=trend.slice(-30).map(r=>`
    <div class="bar-wrap">
      <div class="bar bar-crit" style="height:${Math.max(2,((r.critical||0)/maxCrit)*140)}px" title="${r.day}: ${r.critical} critical"></div>
      <div class="bar-day">${r.day?.slice(5)}</div>
    </div>
  `).join('');

  // Worst files
  document.getElementById('worst-table').innerHTML=worst.map(r=>`
    <tr><td title="${r.filepath}">${r.filepath.split('/').slice(-2).join('/')}</td>
    <td class="crit">${r.n_critical}</td><td class="warn">${r.n_warning||0}</td></tr>
  `).join('');

  // Recent runs
  document.getElementById('runs-table').innerHTML=runs.slice(0,8).map(r=>`
    <tr><td>${r.ts?fmt(r.ts):''}</td><td>${r.git_branch||''}</td>
    <td class="${r.n_critical>0?'crit':''}">${r.n_critical}</td><td>${r.file_count}</td></tr>
  `).join('');

  // Budget
  if(budget.daily_budget||budget.weekly_budget){
    const rows=[];
    if(budget.daily_budget){
      const pct=Math.min(100,(budget.daily_spent/budget.daily_budget)*100);
      const cls=pct>80?'crit':pct>60?'warn':'';
      rows.push(`<div style="margin-bottom:.75rem"><div style="display:flex;justify-content:space-between"><span>Daily</span><span>$${budget.daily_spent.toFixed(4)} / $${budget.daily_budget.toFixed(2)}</span></div><div class="budget-bar"><div class="budget-fill ${cls}" style="width:${pct}%"></div></div></div>`);
    }
    if(budget.weekly_budget){
      const pct=Math.min(100,(budget.weekly_spent/budget.weekly_budget)*100);
      const cls=pct>80?'crit':pct>60?'warn':'';
      rows.push(`<div><div style="display:flex;justify-content:space-between"><span>Weekly</span><span>$${budget.weekly_spent.toFixed(4)} / $${budget.weekly_budget.toFixed(2)}</span></div><div class="budget-bar"><div class="budget-fill ${cls}" style="width:${pct}%"></div></div></div>`);
    }
    document.getElementById('budget-content').innerHTML=rows.join('');
  } else {
    document.getElementById('budget-section').style.display='none';
  }
}

render();
setInterval(render, 30000);  // refresh every 30s
</script>
</body></html>"""


def create_app(port: int = 7777):
    """Create and return the Flask app."""
    try:
        from flask import Flask, Response  # noqa: PLC0415
    except ImportError:
        raise RuntimeError("Dashboard server requires: pip install flask")

    app = Flask(__name__)

    @app.route("/")
    def index():
        return Response(DASHBOARD_HTML, mimetype="text/html")

    @app.route("/api/trend")
    def api_trend():
        from koda.store import get_store
        data, code, headers = _json_response(get_store().trend(days=30))
        return Response(data, status=code, headers=headers)

    @app.route("/api/worst")
    def api_worst():
        from koda.store import get_store
        data, code, headers = _json_response(get_store().worst_files(limit=20, days=30))
        return Response(data, status=code, headers=headers)

    @app.route("/api/runs")
    def api_runs():
        from koda.store import get_store
        data, code, headers = _json_response(get_store().recent_runs(limit=20))
        return Response(data, status=code, headers=headers)

    @app.route("/api/budget")
    def api_budget():
        from koda.budget import get_guard
        guard  = get_guard()
        status = guard.status()
        data, code, headers = _json_response({
            "daily_budget":  status.daily_budget,
            "daily_spent":   status.daily_spent,
            "weekly_budget": status.weekly_budget,
            "weekly_spent":  status.weekly_spent,
            "per_run_budget":status.per_run_budget,
            "daily_pct":     status.daily_pct,
            "weekly_pct":    status.weekly_pct,
        })
        return Response(data, status=code, headers=headers)

    @app.route("/api/health")
    def api_health():
        data, code, headers = _json_response({"status": "ok", "ts": datetime.now(timezone.utc).isoformat()})
        return Response(data, status=code, headers=headers)

    return app


def serve(port: int = 7777, host: str = "127.0.0.1") -> None:
    """Start the dashboard server."""
    from rich.console import Console
    app = create_app(port)
    console = Console()
    console.print(f"[green]✓[/green] koda dashboard → [bold]http://{host}:{port}[/bold]")
    console.print(f"[dim]  API endpoints: /api/trend  /api/worst  /api/runs  /api/budget[/dim]")
    console.print("[dim]  Press Ctrl+C to stop[/dim]")
    app.run(host=host, port=port, debug=False, use_reloader=False)