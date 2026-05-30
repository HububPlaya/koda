"""
koda.dashboard
───────────────
Generates a self-contained HTML report from review findings.
Shareable with your team — no server needed, opens in any browser.

    koda review ./src --html
    koda review ./src --html --output report.html
"""

from __future__ import annotations

import json
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any

from koda import config as cfg

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>koda Report</title>
<style>
  :root {{
    --bg: #0f1117; --panel: #1a1d27; --border: #2e3250;
    --text: #e8eaf0; --dim: #6b7280; --accent: #f5c842;
    --critical: #ef4444; --warning: #f59e0b; --suggestion: #3b82f6;
    --green: #10b981;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'SF Mono', 'Fira Code', monospace; padding: 2rem; }}
  h1 {{ color: var(--accent); font-size: 1.4rem; margin-bottom: 0.25rem; letter-spacing: 0.1em; }}
  .meta {{ color: var(--dim); font-size: 0.8rem; margin-bottom: 2rem; }}
  .summary {{ display: flex; gap: 1.5rem; margin-bottom: 2rem; }}
  .stat {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.5rem; }}
  .stat-num {{ font-size: 2rem; font-weight: bold; }}
  .stat-label {{ font-size: 0.75rem; color: var(--dim); text-transform: uppercase; letter-spacing: 0.1em; }}
  .critical-num {{ color: var(--critical); }}
  .warning-num  {{ color: var(--warning); }}
  .suggestion-num {{ color: var(--suggestion); }}
  .file-block {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 1.5rem; overflow: hidden; }}
  .file-header {{ padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; }}
  .file-name {{ font-weight: bold; font-size: 0.9rem; }}
  .file-count {{ color: var(--dim); font-size: 0.8rem; }}
  .finding {{ padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); display: grid; grid-template-columns: 90px 60px 1fr; gap: 1rem; align-items: start; }}
  .finding:last-child {{ border-bottom: none; }}
  .sev {{ font-size: 0.75rem; font-weight: bold; padding: 0.2rem 0.5rem; border-radius: 4px; text-transform: uppercase; text-align: center; }}
  .sev-critical   {{ background: #7f1d1d; color: var(--critical); }}
  .sev-warning    {{ background: #78350f; color: var(--warning); }}
  .sev-suggestion {{ background: #1e3a5f; color: var(--suggestion); }}
  .line {{ color: var(--dim); font-size: 0.8rem; padding-top: 0.2rem; }}
  .finding-body .title {{ font-size: 0.9rem; margin-bottom: 0.25rem; }}
  .finding-body .detail {{ font-size: 0.8rem; color: var(--dim); line-height: 1.5; }}
  .no-issues {{ padding: 1rem; color: var(--green); font-size: 0.85rem; }}
  .filters {{ display: flex; gap: 0.5rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
  .filter-btn {{ background: var(--panel); border: 1px solid var(--border); color: var(--text); padding: 0.4rem 0.9rem; border-radius: 4px; cursor: pointer; font-size: 0.8rem; font-family: inherit; }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
  .hidden {{ display: none; }}
  .search {{ background: var(--panel); border: 1px solid var(--border); color: var(--text); padding: 0.5rem 1rem; border-radius: 6px; font-family: inherit; font-size: 0.85rem; width: 100%; max-width: 400px; margin-bottom: 1.5rem; }}
  .search:focus {{ outline: none; border-color: var(--accent); }}
</style>
</head>
<body>
<h1>KODA REPORT</h1>
<div class="meta">Generated {timestamp} &nbsp;·&nbsp; {file_count} files &nbsp;·&nbsp; {backend}</div>

<div class="summary">
  <div class="stat"><div class="stat-num critical-num">{n_critical}</div><div class="stat-label">Critical</div></div>
  <div class="stat"><div class="stat-num warning-num">{n_warning}</div><div class="stat-label">Warnings</div></div>
  <div class="stat"><div class="stat-num suggestion-num">{n_suggestion}</div><div class="stat-label">Suggestions</div></div>
  <div class="stat"><div class="stat-num">{n_total}</div><div class="stat-label">Total</div></div>
</div>

<input class="search" type="text" placeholder="Search findings…" oninput="filterSearch(this.value)">

<div class="filters">
  <button class="filter-btn active" onclick="filterSev('all', this)">All</button>
  <button class="filter-btn" onclick="filterSev('critical', this)">Critical</button>
  <button class="filter-btn" onclick="filterSev('warning', this)">Warning</button>
  <button class="filter-btn" onclick="filterSev('suggestion', this)">Suggestion</button>
</div>

<div id="results">
{file_blocks}
</div>

<script>
const data = {json_data};
let activeSev = 'all';
let searchText = '';

function filterSev(sev, btn) {{
  activeSev = sev;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}}

function filterSearch(text) {{
  searchText = text.toLowerCase();
  applyFilters();
}}

function applyFilters() {{
  document.querySelectorAll('.finding').forEach(el => {{
    const sev = el.dataset.sev;
    const text = el.textContent.toLowerCase();
    const sevOk = activeSev === 'all' || sev === activeSev;
    const textOk = !searchText || text.includes(searchText);
    el.classList.toggle('hidden', !(sevOk && textOk));
  }});
}}
</script>
</body>
</html>"""


def _escape(text: str) -> str:
    """Escape HTML special characters to prevent XSS."""
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;"))


def _finding_html(f: Any) -> str:
    sev   = _escape(f.get("severity", "suggestion"))
    line  = _escape(str(f.get("line") or "—"))
    title = _escape(f.get("title", ""))
    detail= _escape(f.get("detail", ""))
    return f"""
    <div class="finding" data-sev="{sev}">
      <div><span class="sev sev-{sev}">{sev}</span></div>
      <div class="line">L{line}</div>
      <div class="finding-body">
        <div class="title">{title}</div>
        <div class="detail">{detail}</div>
      </div>
    </div>"""


def _file_block_html(filename: str, findings: list[Any]) -> str:
    if not findings:
        body = '<div class="no-issues">✓ No issues found</div>'
    else:
        body = "".join(_finding_html(f) for f in findings)

    safe_filename = _escape(filename)
    return f"""
  <div class="file-block">
    <div class="file-header">
      <span class="file-name">{safe_filename}</span>
      <span class="file-count">{len(findings)} finding{'s' if len(findings) != 1 else ''}</span>
    </div>
    {body}
  </div>"""


def generate(
    results: dict[str, list[Any]],
    output: Path | None = None,
    auto_open: bool | None = None,
) -> Path:
    """Generate an HTML report from reviewer results dict."""
    import os
    conf = cfg.get()
    out = output or Path(conf.dashboard_output)
    should_open = auto_open if auto_open is not None else conf.dashboard_auto_open

    all_findings = [f for findings in results.values() for f in findings]
    counts = {s: sum(1 for f in all_findings if f.get("severity") == s)
              for s in ("critical", "warning", "suggestion")}

    file_blocks = "".join(
        _file_block_html(fname, findings)
        for fname, findings in results.items()
    )

    # Convert dataclass findings to dicts if needed
    import dataclasses
    serialisable = {
        k: [dataclasses.asdict(f) if dataclasses.is_dataclass(f) else f for f in v]
        for k, v in results.items()
    }

    html = _HTML_TEMPLATE.format(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M"),
        file_count=len(results),
        backend=os.environ.get("KODA_BACKEND") or os.environ.get("DEVAI_BACKEND", "anthropic"),
        n_critical=counts["critical"],
        n_warning=counts["warning"],
        n_suggestion=counts["suggestion"],
        n_total=len(all_findings),
        file_blocks=file_blocks,
        json_data=json.dumps(serialisable),
    )

    out.write_text(html)

    if should_open:
        webbrowser.open(out.resolve().as_uri())

    return out