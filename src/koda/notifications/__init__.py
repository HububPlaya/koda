"""
koda.notifications
───────────────────
Notification and alerting system.

Submodules:
  channels   — Teams, Discord, Email, SMS, GitLab MR, Bitbucket PR
  alerting   — PagerDuty, OpsGenie
  regression — Regression detection across review runs

All public names are re-exported here for backward compatibility:
  from koda.notifications import send_email, page_pagerduty, check_for_regressions
"""
from __future__ import annotations

import urllib.request  # noqa: F401 — keeps patch path koda.notifications.urllib working

# ── Helpers (used by multiple submodules) ────────────────────────────────────
import logging
from typing import Any

log = logging.getLogger(__name__)


def _sev(finding: Any) -> str:
    return finding.severity if hasattr(finding, "severity") else finding.get("severity", "")


def _counts(results) -> dict:
    """
    Count critical/warning findings from a results dict or flat list.
    Returns a dict with keys: critical, warning, suggestion, total.
    """
    if isinstance(results, dict):
        all_findings = [f for fs in results.values() for f in (fs if isinstance(fs, list) else [])]
    else:
        all_findings = list(results)
    n_crit = sum(1 for f in all_findings if _sev(f) == "critical")
    n_warn = sum(1 for f in all_findings if _sev(f) == "warning")
    return {"critical": n_crit, "warning": n_warn, "suggestion": 0, "total": len(all_findings)}


def _post(url: str, payload: dict, token: str | None = None) -> dict | None:
    """HTTP POST with JSON payload. Used by alerting backends."""
    import json as _json  # noqa: PLC0415
    data = _json.dumps(payload).encode()
    headers: dict = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read()
            if body:
                try:
                    return _json.loads(body)
                except Exception:
                    pass
            return {}  # Success — no/non-JSON body (e.g. Teams 202)
    except Exception as exc:
        log.warning("Notification POST failed: %s", exc)
        return None


# ── Re-exports from submodules ────────────────────────────────────────────────
from koda.notifications.channels import (   # noqa: F401,E402
    send_teams,
    send_discord,
    send_email,
    send_sms,
    post_gitlab_mr_comment,
    post_bitbucket_pr_comment,
)
from koda.notifications.alerting import (   # noqa: F401,E402
    page_pagerduty,
    alert_opsgenie,
)
from koda.notifications.regression import (  # noqa: F401,E402
    check_for_regressions,
)

__all__ = [
    "send_teams", "send_discord", "send_email", "send_sms",
    "post_gitlab_mr_comment", "post_bitbucket_pr_comment",
    "page_pagerduty", "alert_opsgenie",
    "check_for_regressions",
]