"""
koda.notifications.alerting
─────────────────────────────
On-call alerting backends: PagerDuty and OpsGenie.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.request

from koda.notifications import _post  # shared helper

log = logging.getLogger(__name__)

def page_pagerduty(
    results: dict,
    routing_key: str | None = None,
    severity_filter: list[str] | None = None,
) -> bool:
    """
    Trigger a PagerDuty incident for critical findings.
    Uses Events API v2.

    Config:  KODA_PAGERDUTY_ROUTING_KEY (from PagerDuty service integration)
    Install: no extra deps (uses urllib)
    """
    import os, json as _json, urllib.request, urllib.error

    _key    = routing_key or os.environ.get("KODA_PAGERDUTY_ROUTING_KEY") or os.environ.get("DEVAI_PAGERDUTY_ROUTING_KEY", "")
    if not _key:
        return False

    all_f   = [f for fs in results.values() for f in fs]
    filter_ = severity_filter or ["critical"]
    filtered = [f for f in all_f
                if (f.severity if hasattr(f,"severity") else f.get("severity","")) in filter_]
    if not filtered:
        return False

    worst   = filtered[0]
    summary = (f"koda: {len(filtered)} critical finding(s) — "
               f"{worst.title if hasattr(worst,'title') else worst.get('title','')}")

    payload = {
        "routing_key": _key,
        "event_action": "trigger",
        "payload": {
            "summary":   summary,
            "severity":  "critical",
            "source":    "koda",
            "custom_details": {
                "n_critical": len(filtered),
                "files":      list(results.keys())[:5],
                "first_finding": (worst.title if hasattr(worst,"title") else worst.get("title","")),
            }
        }
    }
    req = urllib.request.Request(
        "https://events.pagerduty.com/v2/enqueue",
        data=_json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=10)
        return True
    except Exception:
        return False


# ── OpsGenie integration ──────────────────────────────────────────────────────

def alert_opsgenie(
    results: dict,
    api_key: str | None = None,
    severity_filter: list[str] | None = None,
    team: str | None = None,
) -> bool:
    """
    Create an OpsGenie alert for critical findings.

    Config:  KODA_OPSGENIE_API_KEY
             KODA_OPSGENIE_TEAM (optional — route to specific team)
    """
    import os, json as _json, urllib.request

    _key  = api_key or os.environ.get("KODA_OPSGENIE_API_KEY") or os.environ.get("DEVAI_OPSGENIE_API_KEY", "")
    _team = team    or os.environ.get("KODA_OPSGENIE_TEAM") or os.environ.get("DEVAI_OPSGENIE_TEAM", "")
    if not _key:
        return False

    all_f    = [f for fs in results.values() for f in fs]
    filter_  = severity_filter or ["critical"]
    filtered = [f for f in all_f
                if (f.severity if hasattr(f,"severity") else f.get("severity","")) in filter_]
    if not filtered:
        return False

    worst   = filtered[0]
    message = f"koda: {len(filtered)} critical finding(s) in codebase"
    details = {f"finding_{i+1}": (f.title if hasattr(f,"title") else f.get("title",""))
               for i, f in enumerate(filtered[:5])}

    body: dict = {
        "message":   message,
        "alias":     "koda-critical-findings",
        "source":    "koda",
        "priority":  "P1",
        "details":   details,
    }
    if _team:
        body["responders"] = [{"name": _team, "type": "team"}]

    req = urllib.request.Request(
        "https://api.opsgenie.com/v2/alerts",
        data=_json.dumps(body).encode(),
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"GenieKey {_key}",
        },
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=10)
        return True
    except Exception:
        return False


# ── Finding regression alerts ─────────────────────────────────────────────────