"""
koda.sinks.webhook
───────────────────
POST findings to any HTTP endpoint after a review run.

One webhook config gets you: Slack, PagerDuty, Jira, Linear, Teams,
or any internal system.

koda.toml:
    [sinks.webhook]
    url     = "https://hooks.slack.com/services/XXX/YYY/ZZZ"
    format  = "slack"       # slack | pagerduty | generic
    on      = ["critical"]  # only fire on these severities
    secret  = ""            # HMAC-SHA256 signs the payload if set

Environment variables (override toml):
    KODA_WEBHOOK_URL
    KODA_WEBHOOK_SECRET
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import urllib.request
import urllib.error
from typing import Any


def _sev(f: Any) -> str:
    return f.severity if hasattr(f, "severity") else f.get("severity", "")

def _title(f: Any) -> str:
    return f.title if hasattr(f, "title") else f.get("title", "")

def _detail(f: Any) -> str:
    return f.detail if hasattr(f, "detail") else f.get("detail", "")

def _line(f: Any) -> Any:
    return f.line if hasattr(f, "line") else f.get("line")


def _build_slack_payload(results: dict[str, list[Any]], summary: dict) -> dict:
    criticals = summary["critical"]
    color = "#e53e3e" if criticals > 0 else "#d69e2e" if summary["warning"] > 0 else "#38a169"
    fields = [
        {"title": "Critical", "value": str(criticals),         "short": True},
        {"title": "Warnings", "value": str(summary["warning"]), "short": True},
    ]
    top = []
    for filepath, findings in results.items():
        for f in findings:
            if _sev(f) == "critical":
                top.append(f"• `{filepath}:{_line(f) or '?'}` — {_title(f)}")
        if len(top) >= 5:
            break

    return {
        "attachments": [{
            "color": color,
            "title": f"koda Review — {criticals} critical, {summary['warning']} warnings",
            "text": "\n".join(top) if top else "No critical findings.",
            "fields": fields,
            "footer": "koda",
        }]
    }


def _build_pagerduty_payload(results: dict, summary: dict) -> dict:
    severity_map = {"critical": "critical", "warning": "warning"}
    all_findings = [f for fs in results.values() for f in fs]
    worst = next((f for f in all_findings if _sev(f) == "critical"), None)
    return {
        "routing_key": os.environ.get("PAGERDUTY_ROUTING_KEY", ""),
        "event_action": "trigger",
        "payload": {
            "summary": f"koda: {summary['critical']} critical findings",
            "severity": "critical" if summary["critical"] > 0 else "warning",
            "source": "koda",
            "custom_details": {
                "critical":   summary["critical"],
                "warning":    summary["warning"],
                "suggestion": summary["suggestion"],
                "top_finding": _title(worst) if worst else "",
            },
        },
    }


def _build_generic_payload(results: dict, summary: dict) -> dict:
    return {
        "source": "koda",
        "summary": summary,
        "findings": [
            {
                "filepath": fp,
                "severity": _sev(f),
                "line": _line(f),
                "title": _title(f),
                "detail": _detail(f),
            }
            for fp, findings in results.items()
            for f in findings
        ],
    }


def send(
    results: dict[str, list[Any]],
    url: str | None = None,
    fmt: str = "generic",
    on_severities: list[str] | None = None,
    secret: str | None = None,
) -> bool:
    """
    POST findings to a webhook URL.

    Parameters
    ----------
    results:        reviewer output dict
    url:            webhook URL (falls back to KODA_WEBHOOK_URL)
    fmt:            payload format — 'slack' | 'pagerduty' | 'generic'
    on_severities:  only send if one of these severities present, e.g. ['critical']
    secret:         HMAC-SHA256 signing secret (falls back to KODA_WEBHOOK_SECRET)

    Returns True on success, False on failure (never raises).
    """
    endpoint = url or os.environ.get("KODA_WEBHOOK_URL") or os.environ.get("DEVAI_WEBHOOK_URL", "")
    if not endpoint:
        return False

    all_findings = [f for fs in results.values() for f in fs]
    summary = {s: sum(1 for f in all_findings if _sev(f) == s)
               for s in ("critical", "warning", "suggestion")}

    # Filter by severity gate
    if on_severities:
        if not any(summary.get(s, 0) > 0 for s in on_severities):
            return True  # nothing to send, not an error

    builders = {
        "slack":      _build_slack_payload,
        "pagerduty":  _build_pagerduty_payload,
        "generic":    _build_generic_payload,
    }
    payload = builders.get(fmt, _build_generic_payload)(results, summary)
    body = json.dumps(payload).encode()

    headers = {"Content-Type": "application/json"}

    signing_secret = secret or os.environ.get("KODA_WEBHOOK_SECRET") or os.environ.get("DEVAI_WEBHOOK_SECRET", "")
    if signing_secret:
        sig = hmac.new(signing_secret.encode(), body, hashlib.sha256).hexdigest()
        headers["X-Devai-Signature"] = f"sha256={sig}"

    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except urllib.error.URLError:
        return False