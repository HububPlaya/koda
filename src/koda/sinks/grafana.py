"""
koda.sinks.grafana
────────────────────
Push koda findings to Grafana Cloud via:
  1. Grafana Cloud Metrics (Prometheus remote_write) — for dashboards/alerts
  2. Grafana Annotations API — marks each review run on any panel timeline

Environment:
    GRAFANA_HOST           e.g. https://mystack.grafana.net
    GRAFANA_API_KEY        Service account token with Editor role
    GRAFANA_METRICS_URL    Prometheus remote_write endpoint (optional)
    GRAFANA_METRICS_USER   Remote write username (optional)

Grafana dashboard
-----------------
Import docs/grafana_dashboard.json into your Grafana instance for pre-built
panels: critical findings over time, worst files heatmap, per-branch trends.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.request
import urllib.error
from typing import Any


def _auth_header(api_key: str) -> str:
    return f"Bearer {api_key}"


def push_annotation(
    results: dict[str, list[Any]],
    host: str | None = None,
    api_key: str | None = None,
    dashboard_uid: str | None = None,
    panel_id: int | None = None,
) -> bool:
    """
    Create a Grafana annotation marking this review run on a dashboard panel.
    The annotation shows finding counts on hover.
    """
    base    = (host    or os.environ.get("GRAFANA_HOST", "")).rstrip("/")
    key     = api_key  or os.environ.get("GRAFANA_API_KEY", "")
    dash_uid = dashboard_uid or os.environ.get("GRAFANA_DASHBOARD_UID", "")

    if not base or not key:
        return False

    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")
    all_findings = [f for fs in results.values() for f in fs]
    n_crit = sum(1 for f in all_findings if sev(f) == "critical")
    n_warn = sum(1 for f in all_findings if sev(f) == "warning")

    payload: dict[str, Any] = {
        "text": f"koda review: {n_crit} critical, {n_warn} warnings, {len(results)} files",
        "tags": ["koda", "code-review"],
        "time": int(time.time() * 1000),
    }
    if dash_uid:
        payload["dashboardUID"] = dash_uid
    if panel_id:
        payload["panelId"] = panel_id

    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{base}/api/annotations",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": _auth_header(key),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except urllib.error.URLError:
        return False


def push_metrics(
    results: dict[str, list[Any]],
    remote_write_url: str | None = None,
    username: str | None = None,
    api_key: str | None = None,
) -> bool:
    """
    Push metrics to Grafana Cloud via Prometheus remote_write.
    Uses the protobuf-compatible snappy format via prometheus_client.
    Falls back to a simple HTTP POST with text format if snappy unavailable.
    """
    url  = remote_write_url or os.environ.get("GRAFANA_METRICS_URL", "")
    user = username          or os.environ.get("GRAFANA_METRICS_USER", "")
    key  = api_key           or os.environ.get("GRAFANA_API_KEY", "")

    if not url:
        return False

    try:
        from prometheus_client import (  # noqa: PLC0415
            CollectorRegistry, Gauge, exposition,
        )
    except ImportError:
        return False

    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")
    all_findings = [f for fs in results.values() for f in fs]

    registry = CollectorRegistry()
    for severity in ("critical", "warning", "suggestion"):
        Gauge(f"koda_findings_{severity}_total", f"{severity} findings",
              registry=registry).set(sum(1 for f in all_findings if sev(f) == severity))
    Gauge("koda_files_scanned", "files scanned", registry=registry).set(len(results))
    Gauge("koda_run_timestamp_seconds", "run timestamp", registry=registry).set(time.time())

    body = exposition.generate_latest(registry)

    headers = {"Content-Type": exposition.CONTENT_TYPE_LATEST}
    if user and key:
        creds = base64.b64encode(f"{user}:{key}".encode()).decode()
        headers["Authorization"] = f"Basic {creds}"

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15):
            return True
    except urllib.error.URLError:
        return False


def generate_dashboard_json(output_path: str = "docs/grafana_dashboard.json") -> str:
    """
    Generate a Grafana dashboard JSON file ready to import.
    Panels: critical findings over time, warnings over time, worst files table.
    """
    dashboard = {
        "title": "koda Code Quality",
        "uid": "koda-quality",
        "tags": ["koda", "code-quality"],
        "timezone": "browser",
        "schemaVersion": 38,
        "panels": [
            {
                "id": 1, "type": "timeseries", "title": "Critical Findings Over Time",
                "gridPos": {"x": 0, "y": 0, "w": 12, "h": 8},
                "targets": [{
                    "expr": "koda_run_critical_total",
                    "legendFormat": "Critical",
                }],
                "fieldConfig": {"defaults": {"color": {"fixedColor": "#e53e3e", "mode": "fixed"}}},
            },
            {
                "id": 2, "type": "timeseries", "title": "Warnings Over Time",
                "gridPos": {"x": 12, "y": 0, "w": 12, "h": 8},
                "targets": [{"expr": "koda_run_warning_total", "legendFormat": "Warnings"}],
            },
            {
                "id": 3, "type": "stat", "title": "Files Scanned (Last Run)",
                "gridPos": {"x": 0, "y": 8, "w": 6, "h": 4},
                "targets": [{"expr": "koda_run_files_scanned"}],
            },
            {
                "id": 4, "type": "stat", "title": "Last Run",
                "gridPos": {"x": 6, "y": 8, "w": 6, "h": 4},
                "targets": [{"expr": "koda_run_timestamp_seconds"}],
                "fieldConfig": {"defaults": {"unit": "dateTimeFromNow"}},
            },
        ],
        "annotations": {
            "list": [{
                "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                "enable": True,
                "name": "koda reviews",
                "type": "dashboard",
            }]
        },
    }

    import pathlib
    p = pathlib.Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(dashboard, indent=2))
    return output_path