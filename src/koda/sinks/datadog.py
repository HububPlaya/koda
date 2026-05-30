"""
koda.sinks.datadog
────────────────────
Push koda findings to Datadog as:
  - Custom metrics (gauges) via the Datadog API
  - CI Visibility pipeline spans
  - Events visible in the Datadog event stream

Environment:
    DD_API_KEY       Datadog API key
    DD_SITE          e.g. datadoghq.com (default) or datadoghq.eu
    DD_SERVICE       service name tag (default: koda)
    DD_ENV           environment tag (default: ci)

Grafana users: Datadog has a Grafana datasource plugin — once metrics
are in Datadog they're queryable in Grafana too.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
import urllib.error
from typing import Any


def _api(path: str, payload: dict, api_key: str, site: str = "datadoghq.com") -> bool:
    url = f"https://api.{site}{path}"
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "DD-API-KEY": api_key,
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
    api_key: str | None = None,
    site: str | None = None,
    tags: list[str] | None = None,
) -> bool:
    """
    Push finding counts as Datadog custom metrics (gauges).
    Shows up under Metrics > Explorer as koda.findings.*.
    """
    key  = api_key or os.environ.get("DD_API_KEY", "")
    host = site    or os.environ.get("DD_SITE", "datadoghq.com")
    svc  = os.environ.get("DD_SERVICE", "koda")
    env  = os.environ.get("DD_ENV", "ci")

    if not key:
        return False

    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")
    all_findings = [f for fs in results.values() for f in fs]
    now = int(time.time())

    base_tags = [f"service:{svc}", f"env:{env}"] + (tags or [])

    series = []
    for severity in ("critical", "warning", "suggestion"):
        count = sum(1 for f in all_findings if sev(f) == severity)
        series.append({
            "metric": f"koda.findings.{severity}",
            "type": 3,   # gauge
            "points": [{"timestamp": now, "value": count}],
            "tags": base_tags + [f"severity:{severity}"],
        })

    # Per-file breakdown
    for filepath, findings in results.items():
        fname = os.path.basename(filepath)
        for severity in ("critical", "warning"):
            count = sum(1 for f in findings if sev(f) == severity)
            if count > 0:
                series.append({
                    "metric": f"koda.findings.{severity}",
                    "type": 3,
                    "points": [{"timestamp": now, "value": count}],
                    "tags": base_tags + [f"severity:{severity}", f"file:{fname}"],
                })

    return _api("/api/v2/series", {"series": series}, key, host)


def push_event(
    results: dict[str, list[Any]],
    api_key: str | None = None,
    site: str | None = None,
) -> bool:
    """
    Push a summary event to the Datadog event stream.
    Visible in Events > Explorer and can trigger monitors.
    """
    key  = api_key or os.environ.get("DD_API_KEY", "")
    host = site    or os.environ.get("DD_SITE", "datadoghq.com")
    svc  = os.environ.get("DD_SERVICE", "koda")

    if not key:
        return False

    sev = lambda f: f.severity if hasattr(f, "severity") else f.get("severity", "")
    all_findings = [f for fs in results.values() for f in fs]
    n_crit = sum(1 for f in all_findings if sev(f) == "critical")
    n_warn = sum(1 for f in all_findings if sev(f) == "warning")

    alert_type = "error" if n_crit > 0 else "warning" if n_warn > 0 else "success"
    text_lines = [f"**koda review** completed across {len(results)} file(s).",
                  f"- Critical: {n_crit}",
                  f"- Warnings: {n_warn}"]

    payload = {
        "title": f"koda: {n_crit} critical, {n_warn} warnings",
        "text":  "\n".join(text_lines),
        "alert_type": alert_type,
        "tags": [f"service:{svc}", "source:koda"],
        "source_type_name": "koda",
    }
    return _api("/api/v1/events", payload, key, host)