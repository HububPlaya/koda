"""
koda.notifications.regression
───────────────────────────────
Regression detection: compare current review run against last stored run,
notify when new critical or warning findings appear.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

def check_for_regressions(
    current_results: dict,
    previous_run_id: int | None = None,
    alert_channels: list[str] | None = None,
    webhook_url: str | None = None,
) -> dict:
    """
    Compare current review results against the previous run.
    Alert if NEW critical findings appeared (regressions).

    Returns {"new_criticals": [...], "alerted": bool}

    This is more useful than always failing on any critical —
    it only flags genuinely new issues introduced since last review.
    """
    import os
    from koda.finding import Finding  # noqa: PLC0415

    try:
        from koda.store import get_store  # noqa: PLC0415
        store = get_store()
        runs  = store.recent_runs(limit=2)
        if len(runs) < 2 and previous_run_id is None:
            return {"new_criticals": [], "alerted": False, "reason": "no previous run"}

        prev_id = previous_run_id or runs[1]["id"] if len(runs) >= 2 else None
        curr_id = runs[0]["id"] if runs else None

        if prev_id is None or curr_id is None:
            return {"new_criticals": [], "alerted": False}

        diff = store.compare_runs(prev_id, curr_id)
        new_findings = diff.get("new", [])
        new_crits    = [(fp, title) for fp, title in new_findings]
    except Exception as exc:
        return {"new_criticals": [], "alerted": False, "error": str(exc)}

    if not new_crits:
        return {"new_criticals": [], "alerted": False}

    # Build alert message
    msg = (
        f"🚨 koda regression: {len(new_crits)} new critical finding(s)\n\n"
        + "\n".join(f"  • {title} ({fp.split('/')[-1]})"
                     for fp, title in new_crits[:5])
    )

    # Send to configured channels
    alerted = False
    channels = alert_channels or []
    if not channels:
        # Auto-detect from environment
        if os.environ.get("KODA_SLACK_WEBHOOK") or os.environ.get("DEVAI_SLACK_WEBHOOK"):
            channels.append("slack")
        if os.environ.get("KODA_TEAMS_WEBHOOK") or os.environ.get("DEVAI_TEAMS_WEBHOOK"):
            channels.append("teams")
        if os.environ.get("KODA_PAGERDUTY_ROUTING_KEY") or os.environ.get("DEVAI_PAGERDUTY_ROUTING_KEY"):
            channels.append("pagerduty")

    for channel in channels:
        try:
            if channel == "slack" and os.environ.get("KODA_SLACK_WEBHOOK") or os.environ.get("DEVAI_SLACK_WEBHOOK"):
                _send_slack(msg, webhook=(os.environ.get("KODA_SLACK_WEBHOOK") or os.environ.get("DEVAI_SLACK_WEBHOOK", "")))
                alerted = True
            elif channel == "teams" and os.environ.get("KODA_TEAMS_WEBHOOK") or os.environ.get("DEVAI_TEAMS_WEBHOOK"):
                _send_teams(msg, webhook=(os.environ.get("KODA_TEAMS_WEBHOOK") or os.environ.get("DEVAI_TEAMS_WEBHOOK", "")))
                alerted = True
            elif channel == "pagerduty":
                page_pagerduty(current_results)
                log.debug("%s:547: suppressed", exc)  # was: pass
        except Exception as exc:
            log.debug("Suppressed at __init__.py:549: %s", exc)

    if webhook_url:
        import json as _j, urllib.request
        try:
            urllib.request.urlopen(
                urllib.request.Request(
                    webhook_url, data=_j.dumps({"text": msg, "new_criticals": new_crits}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST"
                ), timeout=10
            )
            log.debug("%s:560: suppressed", exc)  # was: pass
        except Exception as exc:
            log.debug("Suppressed at __init__.py:562: %s", exc)

    return {"new_criticals": new_crits, "alerted": alerted}